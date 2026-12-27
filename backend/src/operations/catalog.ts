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
] as const;

export type OperationId = (typeof operationCatalog)[number]["id"];
export type OperationDefinition = (typeof operationCatalog)[number];

export function getOperationDefinition(id: string): OperationDefinition | null {
  return operationCatalog.find((operation) => operation.id === id) ?? null;
}
