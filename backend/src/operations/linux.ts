import { z } from "zod";
import { defineOperation } from "./controlled-operation.js";

const sysctlAllowlist = {
  "net.ipv4.ip_forward": { min: 0, max: 1 },
  "net.ipv4.tcp_syncookies": { min: 0, max: 1 },
  "net.ipv4.conf.all.rp_filter": { min: 0, max: 2 },
  "vm.swappiness": { min: 0, max: 100 },
  "net.core.somaxconn": { min: 128, max: 65535 },
  "fs.file-max": { min: 1000, max: 2147483647 },
} as const;
const sysctlKeys = Object.keys(sysctlAllowlist) as [keyof typeof sysctlAllowlist, ...Array<keyof typeof sysctlAllowlist>];
const sysctlSchema = z.object({
  key: z.enum(sysctlKeys),
  value: z.string().trim().regex(/^\d{1,10}$/, "El valor sysctl debe ser un entero positivo."),
}).strict().superRefine((input, context) => {
  const bounds = sysctlAllowlist[input.key];
  const numeric = Number(input.value);
  if (!Number.isInteger(numeric) || numeric < bounds.min || numeric > bounds.max) {
    context.addIssue({ code: "custom", path: ["value"], message: `El valor para ${input.key} debe estar entre ${bounds.min} y ${bounds.max}.` });
  }
});

const systemdUnitNameSchema = z.string().trim().min(1, "Indica el nombre de la unidad systemd.").max(120).regex(/^[A-Za-z0-9_.@:-]+\.service$/, "Usa un nombre de unidad .service válido sin rutas ni comodines.");
const systemdUnitSchema = z.object({
  unitName: systemdUnitNameSchema,
  enabled: z.boolean(),
}).strict();
const systemdActiveSchema = z.object({
  unitName: systemdUnitNameSchema,
  action: z.enum(["start", "stop", "restart", "reload"], { message: "La acción debe ser start, stop, restart o reload." }),
}).strict();

export const linuxOperations = [
  defineOperation({
    id: "linux.sysctl.set",
    version: 1,
    title: "Cambiar parámetro sysctl permitido",
    description: "Modifica un parámetro del kernel de la allowlist mediante sysctl, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: sysctlSchema,
    summarize: (params: { key: string; value: string }) => `Cambiar ${params.key} a ${params.value}`,
    connectorCapability: "linux.sysctl",
    async readState({ connector, server, credentials, params }) {
      const key = String(params.key);
      const state = await connector.getSysctlValue(server, credentials, key);
      return { value: state.value, target: `sysctl:${key}` };
    },
    requestedValue: (params) => String(params.value),
    async apply({ connector, server, credentials, params }, value) {
      await connector.setSysctlValue(server, credentials, String(params.key), String(value));
    },
  }),
  defineOperation({
    id: "linux.systemd.unit.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar unidad systemd",
    description: "Ejecuta systemctl enable/disable sobre una unidad .service existente con estado reversible (enabled/disabled). Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: systemdUnitSchema,
    summarize: (params: { unitName: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} unidad ${params.unitName}`,
    connectorCapability: "linux.systemd",
    examples: [{ unitName: "nginx.service", enabled: true }],
    async readState({ connector, server, credentials, params }) {
      const unitName = String(params.unitName);
      const state = await connector.getSystemdUnitEnabledState(server, credentials, unitName);
      if (!["enabled", "disabled"].includes(state.state)) {
        throw new Error(`La unidad ${unitName} está en estado ${state.state} y no se puede activar/desactivar de forma reversible`);
      }
      return { value: state.enabled, target: `systemd:${unitName}` };
    },
    requestedValue: (params) => Boolean(params.enabled),
    async apply({ connector, server, credentials, params }, value) {
      await connector.setSystemdUnitEnabled(server, credentials, String(params.unitName), value === true);
    },
  }),
  defineOperation({
    id: "linux.systemd.unit.set_active",
    version: 1,
    title: "Iniciar, detener o recargar unidad systemd",
    description: "Ejecuta systemctl start/stop/restart/reload sobre una unidad .service activa o inactiva, verifica el estado posterior y revierte si falla. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: systemdActiveSchema,
    summarize: (params: { unitName: string; action: string }) => `Ejecutar systemctl ${params.action} sobre ${params.unitName}`,
    connectorCapability: "linux.systemd",
    examples: [{ unitName: "nginx.service", action: "restart" }],
    async readState({ connector, server, credentials, params }) {
      const unitName = String(params.unitName);
      const state = await connector.getSystemdUnitActiveState(server, credentials, unitName);
      if (!["active", "inactive"].includes(state.state)) {
        throw new Error(`La unidad ${unitName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      if (params.action === "reload" && !state.active) {
        throw new Error(`No se puede recargar la unidad ${unitName} porque no está activa`);
      }
      return { value: state.active, target: `systemd:${unitName}` };
    },
    requestedValue: (params) => String(params.action) !== "stop",
    async apply({ connector, server, credentials, params }, value, options) {
      const action = options.revert ? (value === true ? "start" : "stop") : String(params.action);
      if (action !== "start" && action !== "stop" && action !== "restart" && action !== "reload") throw new Error("Acción systemd no válida");
      await connector.setSystemdUnitActive(server, credentials, String(params.unitName), action);
    },
  }),
];
