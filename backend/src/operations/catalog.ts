import { z } from "zod";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);

const firewallRuleSchema = z.object({
  ruleName: z.string().trim().min(1, "Indica el nombre de la regla de firewall.").max(200).refine(noWildcards, "El nombre de la regla no puede contener comodines ni caracteres de control."),
  enabled: z.boolean(),
}).strict();

const scheduledTaskSchema = z.object({
  taskName: z.string().trim().min(1, "Indica el nombre de la tarea programada.").max(200).refine(noWildcards, "El nombre de la tarea no puede contener comodines ni caracteres de control."),
  taskPath: z.string().trim().min(1).max(260).refine((value) => value.startsWith("\\") && value.endsWith("\\") && !value.includes("..") && !/[\u0000-\u001f\u007f*?]/.test(value), "La ruta de la tarea debe ser absoluta y terminar en \\."),
  enabled: z.boolean(),
}).strict();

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

export const operationCatalog = [
  {
    id: "windows.firewall.rule.set_enabled",
    version: 1,
    title: "Activar o desactivar regla de firewall",
    description: "Cambia el estado habilitado de una regla de Windows Firewall existente. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    schema: firewallRuleSchema,
    summarize: (params: { ruleName: string; enabled: boolean }) => `${params.enabled ? "Activar" : "Desactivar"} regla de firewall "${params.ruleName}"`,
  },
  {
    id: "windows.scheduled_task.set_enabled",
    version: 1,
    title: "Activar o desactivar tarea programada",
    description: "Cambia el estado habilitado de una tarea programada existente en Windows Server. Requiere aprobación de otra persona.",
    os: "windows" as const,
    connector: "winrm" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    schema: scheduledTaskSchema,
    summarize: (params: { taskName: string; taskPath: string; enabled: boolean }) => `${params.enabled ? "Activar" : "Desactivar"} tarea "${params.taskPath}${params.taskName}"`,
  },
  {
    id: "linux.sysctl.set",
    version: 1,
    title: "Cambiar parámetro sysctl permitido",
    description: "Modifica un parámetro del kernel de la allowlist mediante sysctl, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "linux" as const,
    connector: "ssh" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    schema: sysctlSchema,
    summarize: (params: { key: string; value: string }) => `Cambiar ${params.key} a ${params.value}`,
  },
  {
    id: "linux.systemd.unit.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar unidad systemd",
    description: "Ejecuta systemctl enable/disable sobre una unidad .service existente con estado reversible (enabled/disabled). Requiere aprobación de otra persona.",
    os: "linux" as const,
    connector: "ssh" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    schema: systemdUnitSchema,
    summarize: (params: { unitName: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} unidad ${params.unitName}`,
  },
  {
    id: "linux.systemd.unit.set_active",
    version: 1,
    title: "Iniciar, detener o recargar unidad systemd",
    description: "Ejecuta systemctl start/stop/restart/reload sobre una unidad .service activa o inactiva, verifica el estado posterior y revierte si falla. Requiere aprobación de otra persona.",
    os: "linux" as const,
    connector: "ssh" as const,
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible" as const,
    requiresApproval: true,
    supportsDryRun: true,
    schema: systemdActiveSchema,
    summarize: (params: { unitName: string; action: string }) => `Ejecutar systemctl ${params.action} sobre ${params.unitName}`,
  },
] as const;

export type OperationId = (typeof operationCatalog)[number]["id"];
export type OperationDefinition = (typeof operationCatalog)[number];

export function getOperationDefinition(id: string): OperationDefinition | null {
  return operationCatalog.find((operation) => operation.id === id) ?? null;
}
