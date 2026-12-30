import { createHash } from "node:crypto";
import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const RESERVED_NAMES = new Set([
  "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy",
  "www-data", "backup", "list", "irc", "_apt", "nobody", "sshd", "sudo", "wheel", "admin", "shadow",
  "adm", "docker", "lxd", "disk", "systemd-journal", "systemd-network", "systemd-resolve", "messagebus",
  "polkitd", "postgres", "redis", "nginx",
]);

const accountNameSchema = z.string()
  .trim()
  .min(1, "Indica el nombre.")
  .max(32, "El nombre no puede superar 32 caracteres.")
  .regex(/^[a-z_][a-z0-9_-]{0,31}$/, "Usa un nombre en minúsculas con letras, números, guion o guion bajo.")
  .refine((value) => !RESERVED_NAMES.has(value), "El nombre está reservado para una cuenta o grupo del sistema.");

const SHELLS = ["/bin/bash", "/bin/sh", "/usr/sbin/nologin", "/sbin/nologin"] as const;

const userCreateSchema = z.object({
  userName: accountNameSchema,
  shell: z.enum(SHELLS, { message: "El shell debe ser /bin/bash, /bin/sh, /usr/sbin/nologin o /sbin/nologin." }).default("/bin/bash"),
  createHome: z.boolean().default(true),
}).strict();
const userDeleteSchema = z.object({
  userName: accountNameSchema,
  removeHome: z.boolean().default(false),
}).strict();
const userLockedSchema = z.object({ userName: accountNameSchema, locked: z.boolean() }).strict();
const userShellSchema = z.object({
  userName: accountNameSchema,
  shell: z.enum(SHELLS, { message: "El shell debe ser /bin/bash, /bin/sh, /usr/sbin/nologin o /sbin/nologin." }),
}).strict();
const groupSchema = z.object({ groupName: accountNameSchema }).strict();
const groupMemberSchema = z.object({ groupName: accountNameSchema, userName: accountNameSchema }).strict();

const sshPublicKeySchema = z.string()
  .trim()
  .min(1, "Indica la llave pública SSH.")
  .max(4096, "La llave pública SSH es demasiado larga.")
  .regex(/^(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ssh-dss) [A-Za-z0-9+/]+={0,2}(?: [A-Za-z0-9@._ +-]{0,100})?$/, "Usa una llave pública SSH válida en una sola línea.");
const authorizedKeySchema = z.object({ userName: accountNameSchema, publicKey: sshPublicKeySchema }).strict();

const SUDOERS_TEMPLATES = ["service_status", "service_reload", "log_readonly"] as const;
const sudoersTemplateSchema = z.object({
  template: z.enum(SUDOERS_TEMPLATES, { message: "La plantilla debe ser service_status, service_reload o log_readonly." }),
  groupName: accountNameSchema,
  enabled: z.boolean(),
}).strict();

const sshDirectiveAllowedValues: Record<string, (value: string) => boolean> = {
  permitrootlogin: (value) => value === "no" || value === "prohibit-password",
  passwordauthentication: (value) => value === "yes" || value === "no",
  pubkeyauthentication: (value) => value === "yes" || value === "no",
  permitemptypasswords: (value) => value === "no",
  x11forwarding: (value) => value === "yes" || value === "no",
  maxauthtries: (value) => /^([1-9]|10)$/.test(value),
  clientaliveinterval: (value) => /^(0|[1-9]\d{0,3})$/.test(value) && Number(value) <= 3600,
  clientalivecountmax: (value) => /^([1-9]|1\d|20)$/.test(value),
};
const sshDirectiveKeys = Object.keys(sshDirectiveAllowedValues) as [
  keyof typeof sshDirectiveAllowedValues,
  ...Array<keyof typeof sshDirectiveAllowedValues>,
];
const sshDirectiveSchema = z.object({
  directive: z.enum(sshDirectiveKeys, { message: "La directiva SSH no está en la allowlist." }),
  value: z.string().trim().min(1, "Indica el valor de la directiva.").max(32, "El valor es demasiado largo."),
}).strict().superRefine((input, context) => {
  if (sshDirectiveAllowedValues[input.directive]?.(input.value) === false) {
    context.addIssue({ code: "custom", path: ["value"], message: `Valor no permitido para ${input.directive}.` });
  }
});

function assertManageableUser(state: { exists: boolean; userName: string; uid: number | null; isSystem: boolean }, credentials: { username: string }): void {
  if (!state.exists) failPrecondition("El usuario no existe");
  if (state.isSystem || state.uid === null || state.uid < 1000) failPrecondition("No se puede operar sobre una cuenta del sistema");
  if (state.userName === "root" || state.userName === credentials.username) {
    failPrecondition("No se puede operar sobre la cuenta root ni sobre la cuenta del conector SSH");
  }
}

function assertNonSystemGroup(state: { exists: boolean; gid: number | null; isSystem: boolean }): void {
  if (!state.exists) failPrecondition("El grupo no existe");
  if (state.isSystem || state.gid === null || state.gid < 1000) failPrecondition("No se puede operar sobre un grupo del sistema");
}

export const linuxAccessOperations = [
  defineOperation({
    id: "linux.user.create",
    version: 1,
    title: "Crear usuario local Linux",
    description: "Crea una cuenta local sin contraseña (queda bloqueada para contraseña) con shell de allowlist y home opcional. Si falla la verificación, elimina la cuenta creada. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: userCreateSchema,
    summarize: (params: { userName: string; shell?: string }) => `Crear usuario ${params.userName} con shell ${params.shell ?? "/bin/bash"}`,
    connectorCapability: "linux.access",
    examples: [{ userName: "operador_demo", shell: "/bin/bash", createHome: true }],
    warnings: [
      "La cuenta se crea sin contraseña; el acceso queda sujeto a llaves SSH autorizadas o a configuración posterior.",
      "El rollback elimina la cuenta creada y su directorio home.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxUserState(server, credentials, String(params.userName));
      return {
        value: state.exists ? "present" : "absent",
        target: `linux_user:${state.userName}`,
        snapshot: { uid: state.uid, shell: state.shell, locked: state.locked },
      };
    },
    requestedValue: () => "present",
    validateState(state) {
      if (state.value !== "absent") failPrecondition("El usuario ya existe");
    },
    async apply({ connector, server, credentials, params }, value) {
      const userName = String(params.userName);
      if (value !== "present") {
        const current = await connector.getLinuxUserState(server, credentials, userName);
        if (!current.exists) return;
        await connector.deleteLinuxUser(server, credentials, userName, true);
        return;
      }
      await connector.createLinuxUser(server, credentials, {
        userName,
        shell: String(params.shell ?? "/bin/bash"),
        createHome: params.createHome !== false,
      });
    },
  }),
  defineOperation({
    id: "linux.user.delete",
    version: 1,
    title: "Eliminar usuario local Linux",
    description: "Elimina una cuenta local no crítica (UID >= 1000, distinta de root y de la cuenta del conector SSH), opcionalmente con su home. La eliminación no tiene rollback automático. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: userDeleteSchema,
    summarize: (params: { userName: string; removeHome?: boolean }) => `Eliminar usuario ${params.userName}${params.removeHome ? " y su home" : ""}`,
    connectorCapability: "linux.access",
    examples: [{ userName: "operador_demo", removeHome: false }],
    warnings: [
      "La eliminación de la cuenta no tiene rollback automático; revisa procesos, archivos y llaves SSH del usuario antes de aprobar.",
      "Si removeHome es true también se elimina el directorio home y el correo local.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxUserState(server, credentials, String(params.userName));
      return {
        value: state.exists ? "present" : "absent",
        target: `linux_user:${state.userName}`,
        snapshot: { uid: state.uid, isSystem: state.isSystem, exists: state.exists },
      };
    },
    requestedValue: () => "absent",
    validateState(state, { params, credentials }) {
      assertManageableUser({
        exists: state.value === "present",
        userName: String(params.userName),
        uid: (state.snapshot as { uid?: number | null } | undefined)?.uid ?? null,
        isSystem: (state.snapshot as { isSystem?: boolean } | undefined)?.isSystem === true,
      }, credentials);
    },
    async apply({ connector, server, credentials, params }, value, options) {
      if (options.revert) return;
      if (value === "present") return;
      await connector.deleteLinuxUser(server, credentials, String(params.userName), params.removeHome === true);
    },
  }),
  defineOperation({
    id: "linux.user.set_locked",
    version: 1,
    title: "Bloquear o desbloquear contraseña de usuario Linux",
    description: "Bloquea o desbloquea la contraseña de una cuenta local mediante passwd -l/-u, con verificación y rollback. No opera sobre root, cuentas del sistema ni la cuenta del conector SSH.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: userLockedSchema,
    summarize: (params: { userName: string; locked: boolean }) => `${params.locked ? "Bloquear" : "Desbloquear"} contraseña del usuario ${params.userName}`,
    connectorCapability: "linux.access",
    examples: [{ userName: "operador_demo", locked: true }],
    warnings: [
      "Bloquear la contraseña no elimina llaves SSH autorizadas del usuario.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxUserState(server, credentials, String(params.userName));
      return {
        value: state.locked === true ? "locked" : state.locked === false ? "unlocked" : "unknown",
        target: `linux_user:${state.userName}`,
        snapshot: { exists: state.exists, uid: state.uid, isSystem: state.isSystem, locked: state.locked },
      };
    },
    requestedValue: (params) => (params.locked === true ? "locked" : "unlocked"),
    validateState(state, { params, credentials }) {
      const snapshot = state.snapshot as { exists?: boolean; uid?: number | null; isSystem?: boolean; locked?: boolean | null } | undefined;
      assertManageableUser({
        exists: snapshot?.exists === true,
        userName: String(params.userName),
        uid: snapshot?.uid ?? null,
        isSystem: snapshot?.isSystem === true,
      }, credentials);
      if (snapshot?.locked === null || state.value === "unknown") failPrecondition("No se pudo determinar el estado de bloqueo del usuario");
      if (state.value === (params.locked === true ? "locked" : "unlocked")) {
        failPrecondition(params.locked === true ? "El usuario ya está bloqueado" : "El usuario ya está desbloqueado");
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxUserLocked(server, credentials, String(params.userName), value === "locked");
    },
  }),
  defineOperation({
    id: "linux.user.set_shell",
    version: 1,
    title: "Cambiar shell de usuario Linux",
    description: "Cambia el shell de login de una cuenta local a un shell de la allowlist mediante usermod, con verificación y rollback. No opera sobre root, cuentas del sistema ni la cuenta del conector SSH.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: userShellSchema,
    summarize: (params: { userName: string; shell: string }) => `Cambiar shell de ${params.userName} a ${params.shell}`,
    connectorCapability: "linux.access",
    examples: [{ userName: "operador_demo", shell: "/usr/sbin/nologin" }],
    warnings: [
      "Un shell nologin impide el acceso interactivo y puede afectar tareas que usan ese shell.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxUserState(server, credentials, String(params.userName));
      return {
        value: state.shell ?? "unknown",
        target: `linux_user_shell:${state.userName}`,
        snapshot: { exists: state.exists, uid: state.uid, isSystem: state.isSystem, previousShell: state.shell },
      };
    },
    requestedValue: (params) => String(params.shell),
    validateState(state, { params, credentials }) {
      const snapshot = state.snapshot as { exists?: boolean; uid?: number | null; isSystem?: boolean } | undefined;
      assertManageableUser({
        exists: snapshot?.exists === true,
        userName: String(params.userName),
        uid: snapshot?.uid ?? null,
        isSystem: snapshot?.isSystem === true,
      }, credentials);
      if (state.value === String(params.shell)) failPrecondition("El usuario ya tiene ese shell");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxUserShell(server, credentials, String(params.userName), String(value));
    },
  }),
  defineOperation({
    id: "linux.group.create",
    version: 1,
    title: "Crear grupo local Linux",
    description: "Crea un grupo local con groupadd y lo elimina en rollback si falla la verificación. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: groupSchema,
    summarize: (params: { groupName: string }) => `Crear grupo ${params.groupName}`,
    connectorCapability: "linux.access",
    examples: [{ groupName: "operadores_demo" }],
    warnings: [],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxGroupState(server, credentials, String(params.groupName));
      return { value: state.exists ? "present" : "absent", target: `linux_group:${state.groupName}`, snapshot: { gid: state.gid } };
    },
    requestedValue: () => "present",
    validateState(state) {
      if (state.value !== "absent") failPrecondition("El grupo ya existe");
    },
    async apply({ connector, server, credentials, params }, value) {
      const groupName = String(params.groupName);
      if (value !== "present") {
        const current = await connector.getLinuxGroupState(server, credentials, groupName);
        if (!current.exists) return;
        await connector.deleteLinuxGroup(server, credentials, groupName);
        return;
      }
      await connector.createLinuxGroup(server, credentials, groupName);
    },
  }),
  defineOperation({
    id: "linux.group.delete",
    version: 1,
    title: "Eliminar grupo local Linux",
    description: "Elimina un grupo local no crítico (GID >= 1000) con groupdel. La eliminación no tiene rollback automático. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: groupSchema,
    summarize: (params: { groupName: string }) => `Eliminar grupo ${params.groupName}`,
    connectorCapability: "linux.access",
    examples: [{ groupName: "operadores_demo" }],
    warnings: [
      "La eliminación del grupo no tiene rollback automático; verifica permisos de archivos y membresías antes de aprobar.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxGroupState(server, credentials, String(params.groupName));
      return {
        value: state.exists ? "present" : "absent",
        target: `linux_group:${state.groupName}`,
        snapshot: { gid: state.gid, isSystem: state.isSystem, exists: state.exists, members: state.members },
      };
    },
    requestedValue: () => "absent",
    validateState(state) {
      const snapshot = state.snapshot as { isSystem?: boolean } | undefined;
      assertNonSystemGroup({
        exists: state.value === "present",
        gid: (state.snapshot as { gid?: number | null } | undefined)?.gid ?? null,
        isSystem: snapshot?.isSystem === true,
      });
    },
    async apply({ connector, server, credentials, params }, value, options) {
      if (options.revert) return;
      if (value === "present") return;
      await connector.deleteLinuxGroup(server, credentials, String(params.groupName));
    },
  }),
  defineOperation({
    id: "linux.group.member.add",
    version: 1,
    title: "Agregar miembro a grupo local Linux",
    description: "Agrega un usuario local existente a un grupo local no crítico (GID >= 1000) con gpasswd, verifica y revierte si falla. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: groupMemberSchema,
    summarize: (params: { groupName: string; userName: string }) => `Agregar ${params.userName} al grupo ${params.groupName}`,
    connectorCapability: "linux.access",
    examples: [{ groupName: "operadores_demo", userName: "operador_demo" }],
    warnings: [
      "Verifica los permisos asociados al grupo antes de aprobar la membresía.",
    ],
    async readState({ connector, server, credentials, params }) {
      const groupName = String(params.groupName);
      const userName = String(params.userName);
      const group = await connector.getLinuxGroupState(server, credentials, groupName);
      const user = await connector.getLinuxUserState(server, credentials, userName);
      return {
        value: group.members.includes(userName) ? "member" : "not_member",
        target: `linux_group_member:${groupName}:${userName}`,
        snapshot: {
          groupExists: group.exists,
          gid: group.gid,
          groupIsSystem: group.isSystem,
          userExists: user.exists,
          userUid: user.uid,
          userIsSystem: user.isSystem,
        },
      };
    },
    requestedValue: () => "member",
    validateState(state, { params, credentials }) {
      const snapshot = state.snapshot as { groupExists?: boolean; gid?: number | null; groupIsSystem?: boolean; userExists?: boolean; userUid?: number | null; userIsSystem?: boolean } | undefined;
      assertNonSystemGroup({ exists: snapshot?.groupExists === true, gid: snapshot?.gid ?? null, isSystem: snapshot?.groupIsSystem === true });
      assertManageableUser({
        exists: snapshot?.userExists === true,
        userName: String(params.userName),
        uid: snapshot?.userUid ?? null,
        isSystem: snapshot?.userIsSystem === true,
      }, credentials);
      if (state.value === "member") failPrecondition("El usuario ya pertenece al grupo");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxGroupMember(server, credentials, String(params.groupName), String(params.userName), value === "member");
    },
  }),
  defineOperation({
    id: "linux.group.member.remove",
    version: 1,
    title: "Quitar miembro de grupo local Linux",
    description: "Quita un usuario local de un grupo local no crítico (GID >= 1000) con gpasswd, verifica y revierte si falla. Requiere aprobación de otra persona.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: groupMemberSchema,
    summarize: (params: { groupName: string; userName: string }) => `Quitar ${params.userName} del grupo ${params.groupName}`,
    connectorCapability: "linux.access",
    examples: [{ groupName: "operadores_demo", userName: "operador_demo" }],
    warnings: [
      "Quitar la membresía puede revocar acceso a archivos o servicios del grupo.",
    ],
    async readState({ connector, server, credentials, params }) {
      const groupName = String(params.groupName);
      const userName = String(params.userName);
      const group = await connector.getLinuxGroupState(server, credentials, groupName);
      const user = await connector.getLinuxUserState(server, credentials, userName);
      return {
        value: group.members.includes(userName) ? "member" : "not_member",
        target: `linux_group_member:${groupName}:${userName}`,
        snapshot: {
          groupExists: group.exists,
          gid: group.gid,
          groupIsSystem: group.isSystem,
          userExists: user.exists,
          userUid: user.uid,
          userIsSystem: user.isSystem,
        },
      };
    },
    requestedValue: () => "not_member",
    validateState(state, { params, credentials }) {
      const snapshot = state.snapshot as { groupExists?: boolean; gid?: number | null; groupIsSystem?: boolean; userExists?: boolean; userUid?: number | null; userIsSystem?: boolean } | undefined;
      assertNonSystemGroup({ exists: snapshot?.groupExists === true, gid: snapshot?.gid ?? null, isSystem: snapshot?.groupIsSystem === true });
      assertManageableUser({
        exists: snapshot?.userExists === true,
        userName: String(params.userName),
        uid: snapshot?.userUid ?? null,
        isSystem: snapshot?.userIsSystem === true,
      }, credentials);
      if (state.value === "not_member") failPrecondition("El usuario no pertenece al grupo");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxGroupMember(server, credentials, String(params.groupName), String(params.userName), value === "member");
    },
  }),
  defineOperation({
    id: "linux.ssh.directive.set",
    version: 1,
    title: "Cambiar directiva OpenSSH en allowlist",
    description: "Cambia una directiva segura de OpenSSH mediante un archivo drop-in validado con sshd -t, recarga el servicio y verifica la configuración efectiva con sshd -T. Bloquea cambios que puedan cortar el acceso del conector SSH. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 60_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: sshDirectiveSchema,
    summarize: (params: { directive: string; value: string }) => `Cambiar ${params.directive} a ${params.value} en OpenSSH`,
    connectorCapability: "linux.access",
    examples: [{ directive: "passwordauthentication", value: "no" }],
    warnings: [
      "Un cambio incorrecto en OpenSSH puede impedir nuevas conexiones SSH; la operación valida con sshd -t antes de recargar y revierte si falla.",
      "Los cambios se escriben en /etc/ssh/sshd_config.d/99-infraops-<directiva>.conf y requieren que sshd_config incluya ese directorio.",
    ],
    async readState({ connector, server, credentials, params }) {
      const directive = String(params.directive);
      const state = await connector.getLinuxSshDirectiveState(server, credentials, directive);
      return {
        value: state.value,
        target: `sshd:${directive}`,
        snapshot: { dropInFile: state.dropInFile, dropInContent: state.dropInContent },
      };
    },
    requestedValue: (params) => String(params.value).trim(),
    validateState(state, { params, credentials }) {
      const directive = String(params.directive);
      const value = String(params.value).trim();
      const snapshot = state.snapshot as { dropInContent?: string | null; dropInFile?: string } | undefined;
      if (state.value === "" || state.value === "unknown") failPrecondition("No se pudo leer la configuración efectiva de OpenSSH");
      if (state.value === value) failPrecondition("La directiva SSH ya tiene ese valor");
      if (!snapshot?.dropInFile) failPrecondition("No se pudo determinar el archivo drop-in de OpenSSH");
      if (directive === "passwordauthentication" && value === "no" && credentials.password && !credentials.privateKey) {
        failPrecondition("No se puede desactivar PasswordAuthentication porque el conector SSH usa contraseña");
      }
      if (directive === "pubkeyauthentication" && value === "no" && credentials.privateKey && !credentials.password) {
        failPrecondition("No se puede desactivar PubkeyAuthentication porque el conector SSH usa llave privada");
      }
      if (directive === "permitrootlogin" && credentials.username === "root") {
        if (value === "no" || (value === "prohibit-password" && !credentials.privateKey)) {
          failPrecondition("No se puede restringir el acceso SSH de root mientras el conector SSH usa root");
        }
      }
    },
    async apply({ connector, server, credentials, params }, value, options) {
      const directive = String(params.directive);
      const snapshot = options.snapshot as { dropInContent?: string | null } | undefined;
      const content = options.revert ? snapshot?.dropInContent ?? null : `${directive} ${String(value)}\n`;
      await connector.setLinuxSshDropIn(server, credentials, directive, content);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { dropInFile?: string } | undefined;
      const directive = state.target.startsWith("sshd:") ? state.target.slice(5) : undefined;
      return {
        ...(directive ? { sshDirective: directive } : {}),
        ...(snapshot?.dropInFile ? { dropInFile: snapshot.dropInFile } : {}),
      };
    },
  }),
  defineOperation({
    id: "linux.ssh.authorized_key.add",
    version: 1,
    title: "Agregar llave pública SSH autorizada",
    description: "Agrega una llave pública SSH al archivo authorized_keys de un usuario local normal mediante el helper root controlado, con permisos correctos, verificación y rollback. Nunca expone llaves privadas.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: authorizedKeySchema,
    summarize: (params: { userName: string }) => `Agregar llave pública SSH autorizada al usuario ${params.userName}`,
    connectorCapability: "linux.access",
    examples: [{ userName: "operador_demo", publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl operador@ejemplo" }],
    warnings: [
      "La llave concederá acceso SSH al usuario indicado; verifica que sea la llave pública correcta.",
      "No se permite operar sobre root, cuentas del sistema ni la cuenta del conector SSH.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxAuthorizedKeyState(server, credentials, String(params.userName), String(params.publicKey));
      const hash = createHash("sha256").update(String(params.publicKey).trim()).digest("hex").slice(0, 12);
      return {
        value: state.present ? "present" : "absent",
        target: `ssh_authorized_key:${state.userName}:${hash}`,
        snapshot: { present: state.present, userExists: state.userExists, isSystem: state.isSystem, file: state.file },
      };
    },
    requestedValue: () => "present",
    validateState(state, { params, credentials }) {
      const snapshot = state.snapshot as { userExists?: boolean; isSystem?: boolean } | undefined;
      if (snapshot?.userExists !== true) failPrecondition("El usuario no existe");
      if (snapshot?.isSystem === true || String(params.userName) === credentials.username) {
        failPrecondition("No se puede operar sobre una cuenta del sistema ni sobre la cuenta del conector SSH");
      }
      if (state.value === "present") failPrecondition("La llave pública ya está autorizada para este usuario");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxAuthorizedKey(server, credentials, String(params.userName), String(params.publicKey), value === "present");
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { file?: string } | undefined;
      return { ...(snapshot?.file ? { authorizedKeysFile: snapshot.file } : {}) };
    },
  }),
  defineOperation({
    id: "linux.ssh.authorized_key.remove",
    version: 1,
    title: "Quitar llave pública SSH autorizada",
    description: "Quita una llave pública SSH del archivo authorized_keys de un usuario local normal mediante el helper root controlado, con verificación y rollback. No opera sobre root, cuentas del sistema ni la cuenta del conector SSH.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: authorizedKeySchema,
    summarize: (params: { userName: string }) => `Quitar llave pública SSH autorizada del usuario ${params.userName}`,
    connectorCapability: "linux.access",
    examples: [{ userName: "operador_demo", publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl operador@ejemplo" }],
    warnings: [
      "Quitar una llave puede dejar al usuario sin acceso SSH si era su única llave.",
      "No se permite operar sobre root, cuentas del sistema ni la cuenta del conector SSH.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxAuthorizedKeyState(server, credentials, String(params.userName), String(params.publicKey));
      const hash = createHash("sha256").update(String(params.publicKey).trim()).digest("hex").slice(0, 12);
      return {
        value: state.present ? "present" : "absent",
        target: `ssh_authorized_key:${state.userName}:${hash}`,
        snapshot: { present: state.present, userExists: state.userExists, isSystem: state.isSystem, file: state.file },
      };
    },
    requestedValue: () => "absent",
    validateState(state, { params, credentials }) {
      const snapshot = state.snapshot as { userExists?: boolean; isSystem?: boolean } | undefined;
      if (snapshot?.userExists !== true) failPrecondition("El usuario no existe");
      if (snapshot?.isSystem === true || String(params.userName) === credentials.username) {
        failPrecondition("No se puede operar sobre una cuenta del sistema ni sobre la cuenta del conector SSH");
      }
      if (state.value !== "present") failPrecondition("La llave pública no está autorizada para este usuario");
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxAuthorizedKey(server, credentials, String(params.userName), String(params.publicKey), value === "present");
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { file?: string } | undefined;
      return { ...(snapshot?.file ? { authorizedKeysFile: snapshot.file } : {}) };
    },
  }),
  defineOperation({
    id: "linux.sudoers.template.set",
    version: 1,
    title: "Aplicar o quitar plantilla aprobada de sudoers",
    description: "Aplica o elimina una plantilla aprobada de sudoers para un grupo local no crítico mediante el helper root controlado, validando con visudo antes de instalar y con rollback. Requiere aprobación crítica.",
    os: "linux",
    connector: "ssh",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: sudoersTemplateSchema,
    summarize: (params: { template: string; groupName: string; enabled: boolean }) => `${params.enabled ? "Aplicar" : "Quitar"} plantilla sudoers ${params.template} al grupo ${params.groupName}`,
    connectorCapability: "linux.access",
    examples: [{ template: "service_status", groupName: "operadores_demo", enabled: true }],
    warnings: [
      "La plantilla concede permisos elevados acotados al grupo indicado; revisa su alcance antes de aprobar.",
      "Plantillas disponibles: service_status (systemctl status), service_reload (systemctl reload) y log_readonly (journalctl).",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxSudoersTemplateState(server, credentials, String(params.template), String(params.groupName));
      return {
        value: state.present ? "present" : "absent",
        target: `sudoers_template:${state.template}:${state.groupName}`,
        snapshot: { present: state.present, groupExists: state.groupExists, isSystem: state.isSystem, file: state.file },
      };
    },
    requestedValue: (params) => (params.enabled === true ? "present" : "absent"),
    validateState(state, { params }) {
      const snapshot = state.snapshot as { groupExists?: boolean; isSystem?: boolean } | undefined;
      if (snapshot?.groupExists !== true) failPrecondition("El grupo no existe");
      if (snapshot?.isSystem === true) failPrecondition("No se puede aplicar una plantilla sudoers a un grupo del sistema");
      if (state.value === (params.enabled === true ? "present" : "absent")) {
        failPrecondition(params.enabled === true ? "La plantilla ya está aplicada a ese grupo" : "La plantilla no está aplicada a ese grupo");
      }
    },
    async apply({ connector, server, credentials, params }, value) {
      await connector.setLinuxSudoersTemplate(server, credentials, String(params.template), String(params.groupName), value === "present");
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { file?: string } | undefined;
      return { ...(snapshot?.file ? { sudoersFile: snapshot.file } : {}) };
    },
  }),
];
