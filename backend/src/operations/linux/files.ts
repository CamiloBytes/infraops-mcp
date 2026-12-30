import { z } from "zod";
import { defineOperation, failPrecondition } from "../controlled-operation.js";
import { resolveAllowedRemotePath } from "../../services/remote-paths.js";
import type { LinuxFileAclEntry } from "../../interfaces/server-connector.js";

const accountSchema = z.string().trim().min(1).max(64).regex(/^[a-z_][a-z0-9_.-]{0,63}$/, "El nombre de cuenta no es válido.");
const aclEntrySchema = z.object({
  type: z.enum(["user", "group"], { message: "El tipo de ACL debe ser user o group." }),
  name: accountSchema,
  permissions: z.string().regex(/^[r-][w-][x-]$/, "Los permisos ACL deben tener el formato rwx (tres posiciones, por ejemplo r-- o rw-)."),
}).strict();
const aclSchema = z.object({
  path: z.string().trim().min(1).max(4096),
  entries: z.array(aclEntrySchema).min(1).max(20),
}).strict();
const aclRemoveEntrySchema = z.object({ type: z.enum(["user", "group"]), name: accountSchema }).strict();
const aclRemoveSchema = z.object({
  path: z.string().trim().min(1).max(4096),
  entries: z.array(aclRemoveEntrySchema).min(1).max(20),
}).strict();
const quotaSchema = z.object({
  filesystem: z.string().trim().min(1).max(256).regex(/^\/[A-Za-z0-9_./@+-]*$/, "El filesystem debe ser una ruta absoluta.").refine((value) => !value.includes(".."), "El filesystem no puede contener .."),
  targetType: z.enum(["user", "group"], { message: "El tipo de cuota debe ser user o group." }),
  name: accountSchema,
  softKb: z.number().int().min(0).max(1_099_511_627_776),
  hardKb: z.number().int().min(0).max(1_099_511_627_776),
}).strict().refine((value) => value.hardKb === 0 || value.softKb <= value.hardKb, { message: "El límite soft debe ser menor o igual que el hard." });
const exportNameSchema = z.string().trim().min(1).max(32).regex(/^[a-z0-9][a-z0-9_-]{0,31}$/, "El nombre debe usar minúsculas, números, guion o guion bajo.");
const nfsSchema = z.object({
  name: exportNameSchema,
  enabled: z.boolean(),
  path: z.string().trim().min(1).max(4096).optional(),
  clients: z.string().trim().min(1).max(120).regex(/^(?:\*|[A-Za-z0-9:._/*-]+)$/, "Los clientes deben ser *, una IP/CIDR, un host o un rango seguro.").optional(),
  options: z.array(z.enum(["ro", "rw", "sync", "async", "no_subtree_check", "root_squash", "no_root_squash", "all_squash"])).min(1).max(8).optional(),
}).strict().superRefine((value, context) => {
  if (value.enabled) {
    if (!value.path) context.addIssue({ code: "custom", path: ["path"], message: "Indica la ruta del export NFS." });
    if (!value.clients) context.addIssue({ code: "custom", path: ["clients"], message: "Indica los clientes del export NFS." });
    if (!value.options?.length) context.addIssue({ code: "custom", path: ["options"], message: "Indica las opciones del export NFS." });
  }
});
const sambaSchema = z.object({
  name: exportNameSchema,
  enabled: z.boolean(),
  path: z.string().trim().min(1).max(4096).optional(),
  readOnly: z.boolean().optional(),
}).strict().refine((value) => !value.enabled || Boolean(value.path), { message: "Indica la ruta de la carpeta compartida." });

type AclParams = { path: string; entries: LinuxFileAclEntry[] };
type AclRemoveParams = { path: string; entries: Array<{ type: "user" | "group"; name: string }> };
type QuotaParams = { filesystem: string; targetType: "user" | "group"; name: string; softKb: number; hardKb: number };
type NfsParams = { name: string; enabled: boolean; path?: string; clients?: string; options?: string[] };
type SambaParams = { name: string; enabled: boolean; path?: string; readOnly?: boolean };

export const linuxFilesOperations = [
  defineOperation({
    id: "linux.file.acl.set",
    version: 1,
    title: "Aplicar ACL Linux a una ruta permitida",
    description: "Agrega o modifica entradas ACL POSIX (usuario/grupo) en una ruta dentro de fileRoots mediante el helper root controlado, verifica las entradas y restaura la ACL previa si falla. Requiere aprobación crítica.",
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
    schema: aclSchema,
    summarize: (params: AclParams) => `Aplicar ${params.entries.length} entrada(s) ACL a ${params.path}`,
    connectorCapability: "linux.files",
    examples: [{ path: "/var/www/html", entries: [{ type: "user", name: "www-data", permissions: "r-x" }] }],
    warnings: [
      "Las ACL amplían o restringen el acceso de usuarios y grupos al recurso indicado.",
      "Solo se permite dentro de las raíces permitidas del servidor; la ACL previa se guarda para rollback.",
    ],
    async readState({ connector, server, credentials, params }) {
      const resolved = resolveAllowedRemotePath(server, String(params.path), false);
      const state = await connector.getLinuxFileAclState(server, credentials, resolved.root, resolved.path);
      const requested = params.entries as LinuxFileAclEntry[];
      const applied = state.available && state.exists && requested.every((entry) => state.entries.some((current) => current.type === entry.type && current.name === entry.name && current.permissions === entry.permissions));
      return {
        value: applied ? "applied" : "not_applied",
        target: `file_acl:${resolved.path}`,
        snapshot: { available: state.available, exists: state.exists, root: resolved.root, path: resolved.path, aclBase64: state.rawBase64 },
      };
    },
    requestedValue: () => "applied",
    validateState(state) {
      const snapshot = state.snapshot as { available?: boolean; exists?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("Las ACL no están disponibles en el servidor (instala el paquete acl)");
      if (snapshot.exists !== true) failPrecondition("La ruta no existe en el servidor");
      if (state.value === "applied") failPrecondition("La ACL ya contiene las entradas solicitadas");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { root?: string; path?: string; aclBase64?: string } | undefined;
      const resolved = resolveAllowedRemotePath(server, String(params.path), false);
      if (options.revert) {
        if (!snapshot?.aclBase64) throw new Error("No hay snapshot ACL para restaurar");
        await connector.restoreLinuxFileAcl(server, credentials, snapshot.root ?? resolved.root, snapshot.path ?? resolved.path, snapshot.aclBase64);
        return;
      }
      await connector.setLinuxFileAcl(server, credentials, resolved.root, resolved.path, params.entries as LinuxFileAclEntry[]);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { path?: string } | undefined;
      return { ...(snapshot?.path ? { fileAclPath: snapshot.path } : {}), fileAclState: state.value };
    },
  }),
  defineOperation({
    id: "linux.file.acl.remove",
    version: 1,
    title: "Quitar entradas ACL Linux de una ruta permitida",
    description: "Elimina entradas ACL POSIX de usuario o grupo en una ruta dentro de fileRoots mediante el helper root controlado, verifica su ausencia y restaura la ACL previa si falla. Requiere aprobación crítica.",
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
    schema: aclRemoveSchema,
    summarize: (params: AclRemoveParams) => `Quitar ${params.entries.length} entrada(s) ACL de ${params.path}`,
    connectorCapability: "linux.files",
    examples: [{ path: "/var/www/html", entries: [{ type: "user", name: "www-data" }] }],
    warnings: [
      "Quitar una ACL puede retirar permisos explícitos a un usuario o grupo.",
      "Solo se permite dentro de las raíces permitidas del servidor; la ACL previa se guarda para rollback.",
    ],
    async readState({ connector, server, credentials, params }) {
      const resolved = resolveAllowedRemotePath(server, String(params.path), false);
      const state = await connector.getLinuxFileAclState(server, credentials, resolved.root, resolved.path);
      const requested = params.entries as Array<{ type: "user" | "group"; name: string }>;
      const anyPresent = state.available && state.exists && requested.some((entry) => state.entries.some((current) => current.type === entry.type && current.name === entry.name));
      return {
        value: anyPresent ? "present" : "absent",
        target: `file_acl:${resolved.path}`,
        snapshot: { available: state.available, exists: state.exists, root: resolved.root, path: resolved.path, aclBase64: state.rawBase64 },
      };
    },
    requestedValue: () => "absent",
    validateState(state) {
      const snapshot = state.snapshot as { available?: boolean; exists?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("Las ACL no están disponibles en el servidor (instala el paquete acl)");
      if (snapshot.exists !== true) failPrecondition("La ruta no existe en el servidor");
      if (state.value === "absent") failPrecondition("Las entradas ACL indicadas no existen en la ruta");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { root?: string; path?: string; aclBase64?: string } | undefined;
      const resolved = resolveAllowedRemotePath(server, String(params.path), false);
      if (options.revert) {
        if (!snapshot?.aclBase64) throw new Error("No hay snapshot ACL para restaurar");
        await connector.restoreLinuxFileAcl(server, credentials, snapshot.root ?? resolved.root, snapshot.path ?? resolved.path, snapshot.aclBase64);
        return;
      }
      await connector.removeLinuxFileAcl(server, credentials, resolved.root, resolved.path, params.entries as Array<{ type: "user" | "group"; name: string }>);
    },
    resultExtras(state) {
      const snapshot = state.snapshot as { path?: string } | undefined;
      return { ...(snapshot?.path ? { fileAclPath: snapshot.path } : {}), fileAclState: state.value };
    },
  }),
  defineOperation({
    id: "linux.quota.set",
    version: 1,
    title: "Configurar cuota de disco Linux",
    description: "Fija límites soft/hard de bloques para un usuario o grupo en un filesystem con cuotas habilitadas mediante el helper root controlado, verifica los límites observados y restaura los anteriores si falla. Requiere aprobación crítica.",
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
    schema: quotaSchema,
    summarize: (params: QuotaParams) => `Configurar cuota ${params.targetType} ${params.name} en ${params.filesystem}: soft ${params.softKb} KiB / hard ${params.hardKb} KiB`,
    connectorCapability: "linux.files",
    examples: [{ filesystem: "/", targetType: "user", name: "operador_demo", softKb: 1048576, hardKb: 2097152 }],
    warnings: [
      "Los límites de cuota afectan el espacio disponible para la cuenta indicada; 0 significa sin límite.",
      "El filesystem debe tener cuotas habilitadas; el preflight rechaza si las herramientas o cuotas no están disponibles.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxQuotaState(server, credentials, params.targetType as "user" | "group", String(params.name), String(params.filesystem));
      const applied = state.available && state.exists && state.softKb === Number(params.softKb) && state.hardKb === Number(params.hardKb);
      return {
        value: applied ? "configured" : "pending",
        target: `quota:${state.targetType}:${state.name}:${state.filesystem}`,
        snapshot: { available: state.available, exists: state.exists, usedKb: state.usedKb, softKb: state.softKb, hardKb: state.hardKb },
      };
    },
    requestedValue: () => "configured",
    validateState(state) {
      const snapshot = state.snapshot as { available?: boolean; exists?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("Las cuotas no están disponibles o el filesystem no tiene cuotas habilitadas");
      if (snapshot.exists !== true) failPrecondition("La cuenta no tiene registro de cuota en el filesystem indicado");
      if (state.value === "configured") failPrecondition("La cuota ya tiene los límites solicitados");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { softKb?: number | null; hardKb?: number | null } | undefined;
      const targetType = params.targetType as "user" | "group";
      const name = String(params.name);
      const filesystem = String(params.filesystem);
      if (options.revert) {
        await connector.setLinuxQuota(server, credentials, targetType, name, filesystem, snapshot?.softKb ?? 0, snapshot?.hardKb ?? 0);
        return;
      }
      await connector.setLinuxQuota(server, credentials, targetType, name, filesystem, Number(params.softKb), Number(params.hardKb));
    },
    resultExtras(state) {
      return { quotaState: state.value };
    },
  }),
  defineOperation({
    id: "linux.nfs.export.set",
    version: 1,
    title: "Publicar o retirar export NFS Linux",
    description: "Crea o elimina un export NFS administrado en /etc/exports.d/infraops-<nombre>.exports dentro de una raíz permitida, aplica con exportfs y restaura el estado anterior si falla. Requiere aprobación crítica.",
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
    schema: nfsSchema,
    summarize: (params: NfsParams) => `${params.enabled ? "Publicar" : "Retirar"} export NFS ${params.name}`,
    connectorCapability: "linux.files",
    examples: [{ name: "datos", enabled: true, path: "/srv/datos", clients: "192.168.243.0/24", options: ["rw", "sync", "no_subtree_check"] }],
    warnings: [
      "Publicar un export NFS expone una ruta del servidor a los clientes indicados.",
      "Solo se administran archivos /etc/exports.d/infraops-<nombre>.exports; NFS debe estar instalado y activo.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxNfsExportState(server, credentials, String(params.name));
      let resolvedPath: string | null = null;
      if (params.enabled === true) {
        resolvedPath = resolveAllowedRemotePath(server, String(params.path ?? ""), true).path;
      }
      return {
        value: state.present ? "present" : "absent",
        target: `nfs_export:${state.name}`,
        snapshot: { available: state.available, present: state.present, content: state.content, path: resolvedPath ?? state.path, clients: state.clients, options: state.options },
      };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean; present?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("NFS no está disponible o activo en el servidor");
      if (params.enabled === true && snapshot.present === true) failPrecondition("Ya existe un export NFS con ese nombre; retíralo antes de recrearlo");
      if (params.enabled === false && snapshot.present !== true) failPrecondition("El export NFS no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { present?: boolean; content?: string | null } | undefined;
      if (options.revert) {
        await connector.setLinuxNfsExport(server, credentials, String(params.name), snapshot?.present && snapshot.content ? snapshot.content : null);
        return;
      }
      if (params.enabled === true) {
        const resolved = resolveAllowedRemotePath(server, String(params.path ?? ""), true).path;
        const line = `${resolved} ${String(params.clients)}(${(params.options as string[]).join(",")})`;
        await connector.setLinuxNfsExport(server, credentials, String(params.name), line);
      } else {
        await connector.setLinuxNfsExport(server, credentials, String(params.name), null);
      }
    },
    resultExtras(state) {
      return { nfsExportState: state.value };
    },
  }),
  defineOperation({
    id: "linux.samba.share.set",
    version: 1,
    title: "Publicar o retirar recurso compartido Samba Linux",
    description: "Crea o elimina un recurso Samba administrado en /etc/samba/infraops-shares.conf dentro de una raíz permitida, valida con testparm, recarga smbd y restaura el estado anterior si falla. Requiere aprobación crítica.",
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
    schema: sambaSchema,
    summarize: (params: SambaParams) => `${params.enabled ? "Publicar" : "Retirar"} recurso Samba ${params.name}`,
    connectorCapability: "linux.files",
    examples: [{ name: "datos", enabled: true, path: "/srv/datos", readOnly: true }],
    warnings: [
      "Publicar un recurso Samba expone una carpeta a la red según la configuración de Samba.",
      "Solo se administran recursos en /etc/samba/infraops-shares.conf; Samba debe estar instalado y testparm disponible.",
    ],
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getLinuxSambaShareState(server, credentials, String(params.name));
      let resolvedPath: string | null = null;
      if (params.enabled === true) {
        resolvedPath = resolveAllowedRemotePath(server, String(params.path ?? ""), false).path;
      }
      return {
        value: state.present ? "present" : "absent",
        target: `samba_share:${state.name}`,
        snapshot: { available: state.available, present: state.present, path: resolvedPath ?? state.path, readOnly: state.readOnly },
      };
    },
    requestedValue: (params) => params.enabled === true ? "present" : "absent",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { available?: boolean; present?: boolean } | undefined;
      if (snapshot?.available !== true) failPrecondition("Samba no está disponible en el servidor (testparm/smb.conf)");
      if (params.enabled === true && snapshot.present === true) failPrecondition("Ya existe un recurso Samba con ese nombre; retíralo antes de recrearlo");
      if (params.enabled === false && snapshot.present !== true) failPrecondition("El recurso Samba no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const snapshot = options.snapshot as { present?: boolean; path?: string | null; readOnly?: boolean | null } | undefined;
      if (options.revert) {
        if (snapshot?.present && snapshot.path) {
          const resolved = resolveAllowedRemotePath(server, snapshot.path, false);
          await connector.setLinuxSambaShare(server, credentials, String(params.name), resolved.root, resolved.path, snapshot.readOnly === true, true);
        } else {
          await connector.setLinuxSambaShare(server, credentials, String(params.name), "", "", false, false);
        }
        return;
      }
      if (params.enabled === true) {
        const resolved = resolveAllowedRemotePath(server, String(params.path ?? ""), false);
        await connector.setLinuxSambaShare(server, credentials, String(params.name), resolved.root, resolved.path, params.readOnly === true, true);
      } else {
        await connector.setLinuxSambaShare(server, credentials, String(params.name), "", "", false, false);
      }
    },
    resultExtras(state) {
      return { sambaShareState: state.value };
    },
  }),
];
