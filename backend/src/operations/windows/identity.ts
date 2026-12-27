import { z } from "zod";
import type { ControlledOperation, OperationContext } from "../controlled-operation.js";

const windowsLocalGroupSids = {
  remote_desktop_users: "S-1-5-32-555",
  remote_management_users: "S-1-5-32-580",
} as const;
const windowsLocalGroupLabels: Record<keyof typeof windowsLocalGroupSids, string> = {
  remote_desktop_users: "Usuarios de escritorio remoto",
  remote_management_users: "Usuarios de administración remota",
};
const windowsLocalGroupSchema = z.object({
  group: z.enum(["remote_desktop_users", "remote_management_users"], { message: "Selecciona un grupo local permitido." }),
  member: z.string().trim().min(1, "Indica el usuario local.").max(64).regex(/^[A-Za-z0-9_.-]{1,64}$/, "Usa un nombre de usuario local válido sin dominio, rutas ni comodines."),
}).strict();

const protectedWindowsLocalUsers = new Set(["administrator", "guest", "defaultaccount", "wdagutilityaccount"]);
function isProtectedWindowsLocalUser(name: string): boolean {
  return protectedWindowsLocalUsers.has(name.trim().toLowerCase());
}
const windowsLocalUserSchema = z.object({
  userName: z.string().trim().min(1, "Indica el nombre del usuario local.").max(64)
    .regex(/^[A-Za-z0-9_.-]{1,64}$/, "Usa un nombre de usuario local válido sin dominio, rutas ni comodines.")
    .refine((value) => !isProtectedWindowsLocalUser(value), "No se puede operar sobre una cuenta integrada protegida."),
  enabled: z.boolean(),
}).strict();

const windowsRdpSchema = z.object({
  enabled: z.boolean(),
}).strict();

function groupContext(params: Record<string, unknown>): { groupKey: keyof typeof windowsLocalGroupSids; groupSid: string; member: string } {
  const groupKey = String(params.group) as keyof typeof windowsLocalGroupSids;
  const groupSid = windowsLocalGroupSids[groupKey];
  if (!groupSid) throw new Error("Grupo local no permitido");
  return { groupKey, groupSid, member: String(params.member) };
}

async function readLocalGroupMembership(context: OperationContext) {
  const { groupKey, groupSid, member } = groupContext(context.params);
  const state = await context.connector.getLocalGroupMemberState!(context.server, context.credentials, groupSid, member);
  return { value: state.present, target: `local_group:${groupKey}:${member}` };
}

async function applyLocalGroupMembership(context: OperationContext, value: string | boolean): Promise<void> {
  const { groupSid, member } = groupContext(context.params);
  await context.connector.setLocalGroupMember!(context.server, context.credentials, groupSid, member, value === true);
}

export const windowsIdentityOperations = [
  {
    id: "windows.local_group.member.add",
    version: 1,
    title: "Agregar usuario local a grupo permitido",
    description: "Agrega un usuario local a un grupo local no crítico (Usuarios de escritorio remoto o Usuarios de administración remota) usando su SID, con verificación y rollback. Requiere aprobación de otra persona.",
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
    schema: windowsLocalGroupSchema,
    summarize: (params: { group: keyof typeof windowsLocalGroupSids; member: string }) => `Agregar "${params.member}" a ${windowsLocalGroupLabels[params.group]}`,
    connectorMethods: ["getLocalGroupMemberState", "setLocalGroupMember"],
    readState: readLocalGroupMembership,
    requestedValue: () => true,
    apply: applyLocalGroupMembership,
  },
  {
    id: "windows.local_group.member.remove",
    version: 1,
    title: "Quitar usuario local de grupo permitido",
    description: "Quita un usuario local de un grupo local no crítico (Usuarios de escritorio remoto o Usuarios de administración remota) usando su SID, con verificación y rollback. Requiere aprobación de otra persona.",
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
    schema: windowsLocalGroupSchema,
    summarize: (params: { group: keyof typeof windowsLocalGroupSids; member: string }) => `Quitar "${params.member}" de ${windowsLocalGroupLabels[params.group]}`,
    connectorMethods: ["getLocalGroupMemberState", "setLocalGroupMember"],
    readState: readLocalGroupMembership,
    requestedValue: () => false,
    apply: applyLocalGroupMembership,
  },
  {
    id: "windows.local_user.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar usuario local",
    description: "Habilita o deshabilita una cuenta de usuario local existente, con verificación y rollback. Bloquea cuentas integradas protegidas. Requiere aprobación de otra persona.",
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
    schema: windowsLocalUserSchema,
    summarize: (params: { userName: string; enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} usuario local "${params.userName}"`,
    connectorMethods: ["getLocalUserEnabledState", "setLocalUserEnabled"],
    async readState({ connector, server, credentials, params }) {
      const userName = String(params.userName);
      const state = await connector.getLocalUserEnabledState!(server, credentials, userName);
      return { value: state.enabled, target: `local_user:${userName}` };
    },
    requestedValue: (params) => Boolean(params.enabled),
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLocalUserEnabled!(server, credentials, String(params.userName), value === true);
    },
  },
  {
    id: "windows.rdp.set_enabled",
    version: 1,
    title: "Habilitar o deshabilitar Escritorio remoto (RDP)",
    description: "Modifica el valor allowlist fDenyTSConnections del Registro de Windows para habilitar o deshabilitar RDP, con verificación y rollback. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: windowsRdpSchema,
    summarize: (params: { enabled: boolean }) => `${params.enabled ? "Habilitar" : "Deshabilitar"} Escritorio remoto (RDP)`,
    connectorMethods: ["getRdpEnabledState", "setRdpEnabled"],
    async readState({ connector, server, credentials }) {
      const state = await connector.getRdpEnabledState!(server, credentials);
      return { value: state.enabled, target: "rdp" };
    },
    requestedValue: (params) => Boolean(params.enabled),
    async apply({ connector, server, credentials }, value) {
      await connector.setRdpEnabled!(server, credentials, value === true);
    },
  },
] as const satisfies readonly ControlledOperation[];

export { windowsLocalGroupLabels, windowsLocalGroupSids, isProtectedWindowsLocalUser };
