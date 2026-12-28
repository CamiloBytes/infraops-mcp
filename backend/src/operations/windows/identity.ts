import { z } from "zod";
import { defineOperation, failPrecondition, type OperationContext } from "../controlled-operation.js";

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
const windowsLocalUserNameSchema = z.string().trim().min(1, "Indica el nombre del usuario local.").max(64)
  .regex(/^[A-Za-z0-9_.-]{1,64}$/, "Usa un nombre de usuario local válido sin dominio, rutas ni comodines.")
  .refine((value) => !isProtectedWindowsLocalUser(value), "No se puede operar sobre una cuenta integrada protegida.");
const windowsLocalUserDescriptionSchema = z.string().max(48, "La descripción no puede superar 48 caracteres.")
  .refine((value) => !/[\u0000-\u001f\u007f]/.test(value), "La descripción no puede contener caracteres de control.");
const windowsLocalUserPasswordSchema = z.string()
  .min(12, "La contraseña debe tener al menos 12 caracteres.")
  .max(128, "La contraseña no puede superar 128 caracteres.")
  .regex(/^[\x20-\x7E]+$/, "La contraseña solo puede usar caracteres ASCII imprimibles.")
  .meta({ writeOnly: true, format: "password" });
const windowsLocalUserSchema = z.object({
  userName: windowsLocalUserNameSchema,
  enabled: z.boolean(),
}).strict();
const windowsLocalUserCreateSchema = z.object({
  userName: windowsLocalUserNameSchema,
  password: windowsLocalUserPasswordSchema,
  description: windowsLocalUserDescriptionSchema.optional(),
}).strict();
const windowsLocalUserPasswordOperationSchema = z.object({
  userName: windowsLocalUserNameSchema,
  password: windowsLocalUserPasswordSchema,
}).strict();
const windowsLocalUserDescriptionOperationSchema = z.object({
  userName: windowsLocalUserNameSchema,
  description: windowsLocalUserDescriptionSchema,
}).strict();
const windowsLocalUserDeleteSchema = z.object({
  userName: windowsLocalUserNameSchema,
}).strict();

function assertNotManagementAccount(params: Record<string, unknown>, credentials: { username: string }): void {
  const userName = String(params.userName ?? "").trim().toLowerCase();
  const connectorUser = String(credentials.username ?? "").trim().toLowerCase();
  const shortConnectorUser = connectorUser.includes("\\") ? connectorUser.split("\\").pop() ?? connectorUser : connectorUser;
  if (userName && (userName === connectorUser || userName === shortConnectorUser)) {
    failPrecondition("No se puede modificar la cuenta usada por el conector de gestión");
  }
}

const windowsRdpSchema = z.object({
  enabled: z.boolean(),
}).strict();

function groupContext(params: Record<string, unknown>): { groupKey: keyof typeof windowsLocalGroupSids; groupSid: string; member: string } {
  const groupKey = String(params.group) as keyof typeof windowsLocalGroupSids;
  const groupSid = windowsLocalGroupSids[groupKey];
  if (!groupSid) throw new Error("Grupo local no permitido");
  return { groupKey, groupSid, member: String(params.member) };
}

async function readLocalGroupMembership(context: OperationContext<"windows.identity">) {
  const { groupKey, groupSid, member } = groupContext(context.params);
  const state = await context.connector.getLocalGroupMemberState(context.server, context.credentials, groupSid, member);
  return { value: state.present, target: `local_group:${groupKey}:${member}` };
}

async function applyLocalGroupMembership(context: OperationContext<"windows.identity">, value: string | boolean): Promise<void> {
  const { groupSid, member } = groupContext(context.params);
  await context.connector.setLocalGroupMember(context.server, context.credentials, groupSid, member, value === true);
}

export const windowsIdentityOperations = [
  defineOperation({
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
    connectorCapability: "windows.identity",
    readState: readLocalGroupMembership,
    requestedValue: () => true,
    apply: applyLocalGroupMembership,
  }),
  defineOperation({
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
    connectorCapability: "windows.identity",
    readState: readLocalGroupMembership,
    requestedValue: () => false,
    apply: applyLocalGroupMembership,
  }),
  defineOperation({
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
    connectorCapability: "windows.identity",
    async readState({ connector, server, credentials, params }) {
      const userName = String(params.userName);
      const state = await connector.getLocalUserEnabledState(server, credentials, userName);
      return { value: state.enabled, target: `local_user:${userName}` };
    },
    requestedValue: (params) => Boolean(params.enabled),
    validateState(_state, { params, credentials }) {
      assertNotManagementAccount(params, credentials);
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLocalUserEnabled(server, credentials, String(params.userName), value === true);
    },
  }),
  defineOperation({
    id: "windows.local_user.create",
    version: 1,
    title: "Crear usuario local",
    description: "Crea una cuenta de usuario local de Windows con contraseña cifrada en reposo y descripción opcional. Verifica su existencia y elimina la cuenta creada si falla la verificación. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: windowsLocalUserCreateSchema,
    secretParams: ["password"],
    examples: [{ userName: "operador.demo", password: "ExamplePassw0rd!", description: "Cuenta local de ejemplo" }],
    summarize: (params: { userName: string }) => `Crear usuario local "${params.userName}"`,
    connectorCapability: "windows.identity",
    async readState({ connector, server, credentials, params }) {
      const userName = String(params.userName);
      const state = await connector.getWindowsLocalUserState(server, credentials, userName);
      return { value: state.exists ? "present" : "absent", target: `local_user:${userName}`, snapshot: { state } };
    },
    requestedValue: () => "present",
    validateState(state) {
      if (state.value !== "absent") failPrecondition("Ya existe un usuario local con ese nombre");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const userName = String(params.userName);
      if (options.revert) {
        await connector.removeWindowsLocalUser(server, credentials, userName);
        return;
      }
      await connector.createWindowsLocalUser(server, credentials, {
        userName,
        password: String(params.password),
        description: params.description === undefined ? null : String(params.description),
      });
    },
  }),
  defineOperation({
    id: "windows.local_user.set_password",
    version: 1,
    title: "Cambiar contraseña de usuario local",
    description: "Cambia la contraseña de una cuenta local de Windows existente. La contraseña se cifra en reposo, no se registra en auditoría ni en el resultado y no puede recuperarse; por eso la operación no tiene rollback automático. Requiere aprobación de otra persona.",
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
    schema: windowsLocalUserPasswordOperationSchema,
    secretParams: ["password"],
    warnings: ["La contraseña anterior no puede recuperarse; no hay rollback automático."],
    examples: [{ userName: "operador.demo", password: "ExamplePassw0rd!" }],
    summarize: (params: { userName: string }) => `Cambiar contraseña del usuario local "${params.userName}"`,
    connectorCapability: "windows.identity",
    async readState({ connector, server, credentials, params }) {
      const userName = String(params.userName);
      const state = await connector.getWindowsLocalUserState(server, credentials, userName);
      return { value: state.exists ? "present" : "absent", target: `local_user:${userName}`, snapshot: { state } };
    },
    requestedValue: () => "present",
    validateState(state, { params, credentials }) {
      if (state.value !== "present") failPrecondition("El usuario local no existe");
      assertNotManagementAccount(params, credentials);
    },
    async apply({ connector, server, credentials, params }) {
      await connector.setWindowsLocalUserPassword(server, credentials, String(params.userName), String(params.password));
    },
  }),
  defineOperation({
    id: "windows.local_user.set_description",
    version: 1,
    title: "Actualizar descripción de usuario local",
    description: "Actualiza la descripción de una cuenta local de Windows existente con snapshot y rollback. Requiere aprobación de otra persona.",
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
    schema: windowsLocalUserDescriptionOperationSchema,
    summarize: (params: { userName: string }) => `Actualizar descripción del usuario local "${params.userName}"`,
    connectorCapability: "windows.identity",
    async readState({ connector, server, credentials, params }) {
      const userName = String(params.userName);
      const state = await connector.getWindowsLocalUserState(server, credentials, userName);
      return {
        value: state.exists ? (state.description ?? "") : "absent",
        target: `local_user:${userName}`,
        snapshot: { state },
      };
    },
    requestedValue: (params) => String(params.description ?? ""),
    validateState(state) {
      const snapshot = state.snapshot as { state?: { exists?: boolean } } | undefined;
      if (!snapshot?.state?.exists) failPrecondition("El usuario local no existe");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setWindowsLocalUserDescription(server, credentials, String(params.userName), String(value));
    },
  }),
  defineOperation({
    id: "windows.local_user.delete",
    version: 1,
    title: "Eliminar usuario local",
    description: "Elimina una cuenta de usuario local de Windows no protegida. La eliminación no es reversible: no se recuperan contraseña, SID ni perfil. Requiere aprobación de otra persona.",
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
    schema: windowsLocalUserDeleteSchema,
    warnings: ["La eliminación de la cuenta local no es reversible."],
    examples: [{ userName: "operador.demo" }],
    summarize: (params: { userName: string }) => `Eliminar usuario local "${params.userName}"`,
    connectorCapability: "windows.identity",
    async readState({ connector, server, credentials, params }) {
      const userName = String(params.userName);
      const state = await connector.getWindowsLocalUserState(server, credentials, userName);
      return { value: state.exists ? "present" : "absent", target: `local_user:${userName}`, snapshot: { state } };
    },
    requestedValue: () => "absent",
    validateState(state, { params, credentials }) {
      if (state.value !== "present") failPrecondition("El usuario local no existe");
      assertNotManagementAccount(params, credentials);
    },
    async apply({ connector, server, credentials, params }) {
      await connector.removeWindowsLocalUser(server, credentials, String(params.userName));
    },
  }),
  defineOperation({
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
    connectorCapability: "windows.identity",
    async readState({ connector, server, credentials }) {
      const state = await connector.getRdpEnabledState(server, credentials);
      return { value: state.enabled, target: "rdp" };
    },
    requestedValue: (params) => Boolean(params.enabled),
    async apply({ connector, server, credentials }, value) {
      await connector.setRdpEnabled(server, credentials, value === true);
    },
  }),
];

export { windowsLocalGroupLabels, windowsLocalGroupSids, isProtectedWindowsLocalUser };
